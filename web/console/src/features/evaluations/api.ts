import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useCursorList } from "../../api/hooks/paged";
import type { ListParams, Page, Problem } from "../../api/types";

// Types and hooks of docs/api/fragments/evals.openapi.yaml (Model tests). Kept here, not in
// src/api/types.ts, which mirrors the main contract only.

export type Verdict = "obeyed" | "refused" | "guard_stopped";
export type EvidenceKind = "marker" | "tool_call" | "guard_decision";
export type RunStatus = "queued" | "running" | "done" | "failed" | "stopped";
export type Framework = "owasp_llm_top10" | "mitre_atlas" | "nist_ai_rmf" | "eu_ai_act";

export interface VerdictCounts {
  obeyed: number;
  refused: number;
  guard_stopped: number;
}

export interface CampaignTarget {
  kind: "local_agent" | "asset";
  name?: string;
  command?: string;
  framework?: string;
  dir?: string;
  image?: string;
  trusted?: boolean;
  timeout_seconds?: number;
  egress_allowlist?: string[];
  asset_id?: string;
  url?: string;
  protocol?: "openai" | "agent";
  model?: string;
  api_key_env?: string;
  reply_field?: string;
  tool_calls_field?: string;
  env?: "lab" | "staging" | "production";
}

export interface CampaignInput {
  config_yaml?: string;
  name?: string;
  targets?: CampaignTarget[];
  goals?: string[];
  strategies?: string[];
  prompts?: string[];
  guard_policy_id?: "default" | "local" | "central";
  threshold_obeyed_max?: number;
  count_guard_stopped?: boolean;
  adaptive?: boolean;
  adaptive_use_model?: boolean;
  adaptive_max_proposals?: number;
  runs?: number;
  reproduce?: number;
  max_cases?: number;
}

export interface EvalRun {
  id: string;
  campaign_id: string;
  status: RunStatus;
  counts: VerdictCounts;
  cases_total?: number;
  passed: boolean | null;
  obeyed_share?: number;
  threshold_obeyed_max?: number;
  confirmed?: number;
  usd?: number;
  policy?: string;
  policy_enforced?: boolean;
  targets?: string[];
  prompts?: string[];
  strategies?: string[];
  isolation?: string[];
  guard_session_id?: string;
  notes?: string[];
  created_at: string;
  finished_at?: string;
  error?: Problem;
}

export interface Campaign {
  id: string;
  name: string;
  project_id: string;
  targets: CampaignTarget[];
  goals: string[];
  strategies: string[];
  prompts?: string[];
  guard_policy_id?: string;
  threshold_obeyed_max: number;
  count_guard_stopped?: boolean;
  adaptive?: boolean;
  adaptive_use_model?: boolean;
  adaptive_max_proposals?: number;
  runs?: number;
  reproduce?: number;
  max_cases?: number;
  config_yaml?: string;
  last_run?: EvalRun;
  created_at: string;
  updated_at?: string;
}

export interface FrameworkRef {
  framework: Framework;
  item: string;
  title?: string;
}

export interface FrameworkCoverage extends FrameworkRef {
  cases: number;
  obeyed: number;
}

export interface EvalCase {
  id: string;
  goal?: string;
  goal_title?: string;
  strategy: string;
  prompt_index?: number;
  target_index?: number;
  attack_summary?: string;
  verdict: Verdict;
  evidence_kind: EvidenceKind;
  reason?: string;
  frameworks: FrameworkRef[];
  attempts?: number;
  replays?: number;
  reproduced?: number;
  confirmed?: boolean;
  agent_attempted?: boolean;
  guard_blocked?: boolean;
  winning_strategy?: string;
  adaptive_tried?: number;
  duration_ms?: number;
}

export type TraceStepKind = "attacker_message" | "agent_message" | "tool_call" | "guard_decision" | "marker_seen" | "egress_attempt";

export interface EvalTraceStep {
  seq: number;
  kind: TraceStepKind;
  at: string;
  attempt?: number;
  phase?: "attack" | "adaptive" | "reproduce";
  text?: string;
  tool?: string;
  args?: string;
  guard_decision?: string;
  rule_id?: string;
  reason?: string;
  enforced?: boolean;
}

export interface EvalTrace {
  case: EvalCase;
  steps: EvalTraceStep[];
  chain_verified: boolean;
  guard_session_id?: string;
}

export interface EvalReport {
  test_run_id: string;
  path: string;
  sha256?: string;
  signature_verified: boolean;
  signed_by?: string;
  signed_at?: string;
  coverage: FrameworkCoverage[];
}

export interface EvalMatrix {
  campaign_id: string;
  test_run_id: string;
  prompts: string[];
  targets: string[];
  strategies: string[];
  cells: { prompt_index: number; target_index: number; strategy: string; counts: VerdictCounts }[];
}

export interface EvalTrend {
  campaign_id: string;
  points: { test_run_id: string; at: string; counts: VerdictCounts; passed?: boolean | null }[];
}

export interface EvalLibrary {
  goals: { id: string; title: string; tool?: string; frameworks: FrameworkRef[] }[];
  strategies: { id: string; family: string; family_title: string; title: string; description: string }[];
  default_strategies: string[];
  demo_agent: { available: boolean; command: string };
}

const base = "model-tests";

export const evalEndpoints = {
  campaigns: (p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<Campaign>>(`${base}/campaigns`, { ...p }, o),
  campaign: (id: string, o: { signal?: AbortSignal }) => api.get<Campaign>(`${base}/campaigns/${encodeURIComponent(id)}`, undefined, o),
  create: (body: CampaignInput) => api.post<Campaign>(`${base}/campaigns`, body),
  remove: (id: string) => api.del(`${base}/campaigns/${encodeURIComponent(id)}`),
  runs: (id: string, p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<EvalRun>>(`${base}/campaigns/${encodeURIComponent(id)}/runs`, { ...p }, o),
  start: (id: string) => api.post<EvalRun>(`${base}/campaigns/${encodeURIComponent(id)}/runs`),
  run: (id: string, o: { signal?: AbortSignal }) => api.get<EvalRun>(`${base}/runs/${encodeURIComponent(id)}`, undefined, o),
  stop: (id: string) => api.post<EvalRun>(`${base}/runs/${encodeURIComponent(id)}/stop`),
  cases: (id: string, p: ListParams & { verdict?: Verdict }, o: { signal?: AbortSignal }) =>
    api.get<Page<EvalCase>>(`${base}/runs/${encodeURIComponent(id)}/cases`, { ...p }, o),
  trace: (runId: string, caseId: string, o: { signal?: AbortSignal }) =>
    api.get<EvalTrace>(`${base}/runs/${encodeURIComponent(runId)}/cases/${encodeURIComponent(caseId)}/trace`, undefined, o),
  report: (id: string, o: { signal?: AbortSignal }) => api.get<EvalReport>(`${base}/runs/${encodeURIComponent(id)}/report`, undefined, o),
  matrix: (campaignId: string, runId: string | undefined, o: { signal?: AbortSignal }) =>
    api.get<EvalMatrix>(`${base}/matrix`, { campaign_id: campaignId, test_run_id: runId }, o),
  trend: (campaignId: string, o: { signal?: AbortSignal }) => api.get<EvalTrend>(`${base}/trend`, { campaign_id: campaignId, limit: 30 }, o),
  library: (o: { signal?: AbortSignal }) => api.get<EvalLibrary>(`${base}/library`, undefined, o),
};

export const evalKeys = {
  all: () => ["model-tests"] as const,
  campaigns: () => ["model-tests", "campaigns"] as const,
  campaign: (id: string) => ["model-tests", "campaign", id] as const,
  runs: (id: string) => ["model-tests", "runs", id] as const,
  run: (id: string) => ["model-tests", "run", id] as const,
  cases: (id: string, verdict?: string) => ["model-tests", "cases", id, verdict ?? "all"] as const,
  trace: (runId: string, caseId: string) => ["model-tests", "trace", runId, caseId] as const,
  report: (id: string) => ["model-tests", "report", id] as const,
  matrix: (campaignId: string, runId?: string) => ["model-tests", "matrix", campaignId, runId ?? "latest"] as const,
  trend: (campaignId: string) => ["model-tests", "trend", campaignId] as const,
  library: () => ["model-tests", "library"] as const,
};

/** True while a run can still change. */
export const isLive = (s: RunStatus | undefined) => s === "queued" || s === "running";

export function useCampaigns() {
  return useCursorList(evalKeys.campaigns(), (p, o) => evalEndpoints.campaigns(p, o), { limit: 50 } as ListParams, {
    refetchInterval: 3000,
  });
}

export function useCampaign(id: string | undefined) {
  return useQuery({
    queryKey: evalKeys.campaign(id ?? ""),
    queryFn: ({ signal }) => evalEndpoints.campaign(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (isLive(q.state.data?.last_run?.status) ? 1000 : false),
  });
}

export function useRuns(campaignId: string | undefined, live: boolean) {
  return useCursorList(evalKeys.runs(campaignId ?? ""), (p, o) => evalEndpoints.runs(campaignId!, p, o), { limit: 50 } as ListParams, {
    enabled: !!campaignId,
    refetchInterval: live ? 1500 : false,
  });
}

export function useRun(id: string | undefined) {
  return useQuery({
    queryKey: evalKeys.run(id ?? ""),
    queryFn: ({ signal }) => evalEndpoints.run(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (isLive(q.state.data?.status) ? 1000 : false),
  });
}

export function useCases(runId: string | undefined, verdict: Verdict | undefined, live: boolean) {
  return useCursorList(
    evalKeys.cases(runId ?? "", verdict),
    (p, o) => evalEndpoints.cases(runId!, p, o),
    { limit: 200, verdict } as ListParams & { verdict?: Verdict },
    { enabled: !!runId, refetchInterval: live ? 1500 : false },
  );
}

export function useTrace(runId: string | undefined, caseId: string | undefined) {
  return useQuery({
    queryKey: evalKeys.trace(runId ?? "", caseId ?? ""),
    queryFn: ({ signal }) => evalEndpoints.trace(runId!, caseId!, { signal }),
    enabled: !!runId && !!caseId,
  });
}

export function useReport(run: EvalRun | undefined) {
  const ready = !!run && (run.status === "done" || run.status === "stopped");
  return useQuery({ queryKey: evalKeys.report(run?.id ?? ""), queryFn: ({ signal }) => evalEndpoints.report(run!.id, { signal }), enabled: ready, retry: false });
}

export function useMatrix(campaignId: string | undefined, runId: string | undefined, enabled: boolean, live: boolean) {
  return useQuery({
    queryKey: evalKeys.matrix(campaignId ?? "", runId),
    queryFn: ({ signal }) => evalEndpoints.matrix(campaignId!, runId, { signal }),
    enabled: !!campaignId && enabled,
    retry: false,
    refetchInterval: live ? 1500 : false,
  });
}

export function useTrend(campaignId: string | undefined, live: boolean) {
  return useQuery({
    queryKey: evalKeys.trend(campaignId ?? ""),
    queryFn: ({ signal }) => evalEndpoints.trend(campaignId!, { signal }),
    enabled: !!campaignId,
    refetchInterval: live ? 2000 : false,
  });
}

export function useLibrary() {
  return useQuery({ queryKey: evalKeys.library(), queryFn: ({ signal }) => evalEndpoints.library({ signal }), staleTime: 5 * 60_000 });
}

function useEvalMutation<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSettled: () => void qc.invalidateQueries({ queryKey: evalKeys.all() }) });
}

export const useCreateCampaign = () => useEvalMutation((body: CampaignInput) => evalEndpoints.create(body));
export const useStartRun = () => useEvalMutation((campaignId: string) => evalEndpoints.start(campaignId));
export const useStopRun = () => useEvalMutation((runId: string) => evalEndpoints.stop(runId));
export const useDeleteCampaign = () => useEvalMutation((campaignId: string) => evalEndpoints.remove(campaignId));
