import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../api/client";
import { useCursorList } from "../../api/hooks/paged";
import type { AutomationLevel, ListParams, Page } from "../../api/types";

// Types and hooks of docs/api/fragments/automation.openapi.yaml (scheduled jobs).

export type JobState = "paused" | "active" | "stopped_by_kill_switch" | "over_budget";
export type TriggerKind =
  | "pull_request"
  | "finding_created"
  | "finding_due_soon"
  | "dependency_advisory"
  | "advisory_exploited"
  | "guard_hold"
  | "incident_opened"
  | "restore_failed";

export interface Schedule {
  cron: string;
  timezone?: string;
}

export interface Trigger {
  kind: TriggerKind;
  filter?: string;
}

export interface JobBudget {
  per_run_usd?: number;
  per_day_usd?: number;
  per_month_usd?: number;
}

/** The most a job may change before a person looks. 0 or nothing means Kestiro's own limit. */
export interface JobCaps {
  pull_requests?: number;
  rules?: number;
  rows?: number;
  failures?: number;
}

/** A Guard policy a job can run under, on top of the ones already in force. */
export interface JobPolicy {
  id: string;
  name: string;
  about: string;
  problem?: string;
  own_file: boolean;
}

export interface JobInput {
  preset_id?: string;
  name?: string;
  prompt?: string;
  project_id?: string;
  skills?: string[];
  extensions?: string[];
  schedule?: Schedule;
  triggers?: Trigger[];
  max_level?: AutomationLevel;
  budget?: JobBudget;
  guard_policy_id?: string;
  model?: string;
  paths?: string[];
  asset_ids?: string[];
  environment?: "lab" | "staging" | "production";
  memory?: boolean;
  caps?: JobCaps;
  send_result?: boolean;
}

export interface Job {
  id: string;
  name: string;
  preset_id?: string;
  prompt: string;
  project_id: string;
  skills: string[];
  extensions: string[];
  schedule?: Schedule;
  triggers: Trigger[];
  max_level: AutomationLevel;
  budget: Required<JobBudget>;
  guard_policy_id?: string;
  model?: string;
  paths: string[];
  asset_ids: string[];
  environment?: string;
  memory: boolean;
  caps: JobCaps;
  send_result: boolean;
  /** The model its runs use now. A change of model pauses the job until it is reviewed. */
  uses_model?: string;
  state: JobState;
  state_reason?: string;
  running: boolean;
  fingerprint: string;
  reviewed: boolean;
  reviewed_by?: string;
  reviewed_at?: string;
  next_run_at?: string;
  last_run_at?: string;
  spent_today_usd: number;
  spent_month_usd: number;
  created_at: string;
}

export interface Preset {
  id: string;
  name: string;
  description: string;
  defaults: JobInput;
}

export interface JobRun {
  id: string;
  scheduled_job_id: string;
  thread_id?: string;
  cause: "schedule" | "trigger" | "manual";
  status: "running" | "finished" | "failed" | "stopped" | "skipped_over_budget";
  source?: string;
  detail?: string;
  usd: number;
  started_at: string;
  finished_at?: string;
}

export interface JobNote {
  seq: number;
  run_id?: string;
  at: string;
  text: string;
}

export const jobKeys = {
  all: () => ["scheduled-jobs"] as const,
  list: () => ["scheduled-jobs", "list"] as const,
  presets: () => ["scheduled-jobs", "presets"] as const,
  policies: () => ["scheduled-jobs", "policies"] as const,
  detail: (id: string) => ["scheduled-jobs", "detail", id] as const,
  runs: (id: string) => ["scheduled-jobs", "runs", id] as const,
  notes: (id: string) => ["scheduled-jobs", "notes", id] as const,
};

const enc = encodeURIComponent;
const base = "scheduled-jobs";

export const jobEndpoints = {
  list: (p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<Job>>(base, { ...p }, o),
  presets: (o: { signal?: AbortSignal }) => api.get<{ items: Preset[] }>(`${base}/presets`, undefined, o),
  policies: (o: { signal?: AbortSignal }) => api.get<{ items: JobPolicy[] }>(`${base}/policies`, undefined, o),
  get: (id: string, o: { signal?: AbortSignal }) => api.get<Job>(`${base}/${enc(id)}`, undefined, o),
  create: (body: JobInput) => api.post<Job>(base, body),
  update: (id: string, body: JobInput) => api.patch<Job>(`${base}/${enc(id)}`, body),
  remove: (id: string) => api.del(`${base}/${enc(id)}`),
  review: (id: string, fingerprint: string) => api.post<Job>(`${base}/${enc(id)}/review`, { fingerprint }),
  pause: (id: string) => api.post<Job>(`${base}/${enc(id)}/pause`),
  resume: (id: string) => api.post<Job>(`${base}/${enc(id)}/resume`),
  run: (id: string) => api.post<JobRun>(`${base}/${enc(id)}/run`),
  runs: (id: string, p: ListParams, o: { signal?: AbortSignal }) => api.get<Page<JobRun>>(`${base}/${enc(id)}/runs`, { ...p }, o),
  notes: (id: string, o: { signal?: AbortSignal }) => api.get<{ items: JobNote[] }>(`${base}/${enc(id)}/notes`, undefined, o),
};

export function useJobs() {
  return useCursorList(jobKeys.list(), (p, o) => jobEndpoints.list(p, o), { limit: 100 } as ListParams, { refetchInterval: 5000 });
}

export function usePresets() {
  return useQuery({ queryKey: jobKeys.presets(), queryFn: ({ signal }) => jobEndpoints.presets({ signal }), staleTime: Infinity });
}

export function useJobPolicies() {
  return useQuery({ queryKey: jobKeys.policies(), queryFn: ({ signal }) => jobEndpoints.policies({ signal }) });
}

export function useJob(id: string | undefined) {
  return useQuery({
    queryKey: jobKeys.detail(id ?? ""),
    queryFn: ({ signal }) => jobEndpoints.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data?.running ? 1500 : 5000),
  });
}

export function useJobRuns(id: string | undefined, live: boolean) {
  return useCursorList(jobKeys.runs(id ?? ""), (p, o) => jobEndpoints.runs(id!, p, o), { limit: 50 } as ListParams, {
    enabled: !!id,
    refetchInterval: live ? 1500 : 10000,
  });
}

export function useJobNotes(id: string | undefined) {
  return useQuery({ queryKey: jobKeys.notes(id ?? ""), queryFn: ({ signal }) => jobEndpoints.notes(id!, { signal }), enabled: !!id });
}

export function useJobAction<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSuccess: () => void qc.invalidateQueries({ queryKey: jobKeys.all() }) });
}
