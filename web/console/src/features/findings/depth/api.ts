// What a leaked key opens, searches over all projects, money at risk and scan profiles.
// Contract: docs/api/fragments/scan-depth.openapi.yaml.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../../api/client";
import { qk } from "../../../api";
import type { ScanProfilePlan } from "../../../api/types";

const enc = encodeURIComponent;

export interface KeyReachAnswer {
  provider: string;
  kind: string;
  credential: string;
  live: boolean;
  account?: string;
  summary: string;
  data?: string;
  level?: "read" | "write" | "admin";
  access: { kind: string; name: string; level?: string; private?: boolean }[] | null;
  total: number;
  limits?: string[] | null;
  calls: string[] | null;
  checked_at: string;
}

export interface KeyReach {
  answer: KeyReachAnswer | null;
  guide: { service?: string; what: string; automatic: "all" | "revoke" | "check" | "none"; page?: string; steps: string[] };
}

export interface HuntResult {
  rule: { id: string; title: string; call?: string };
  projects: { id: string; name: string; files_searched: number; found: number; new: number; problem?: string }[];
  found: { project_id: string; project: string; uid: string; id: string; file: string; line: number; snippet: string; new: boolean }[];
  new: number;
}

export interface ImpactNumbers {
  currency: string;
  records?: number;
  cost_per_record?: number;
  outage_hours?: number;
  outage_cost_per_hour?: number;
  payments_per_day?: number;
  serious_loss?: number;
}

export interface ProjectImpact {
  numbers: ImpactNumbers | null;
  findings_changed: number;
}

export interface ScanProfile {
  name: string;
  description?: string;
  checks: string[];
  depth: "quick" | "standard" | "deep";
  budget_usd?: number;
  exclude?: string[];
  instructions?: string;
  source: "built-in" | "project";
  file?: string;
  plan: ScanProfilePlan;
}

export interface SaveProfile {
  description?: string;
  checks: string[];
  depth: ScanProfile["depth"];
  budget_usd?: number;
}

const keys = {
  reach: (id: string) => ["scan-depth", "reach", id] as const,
  impact: (id: string) => ["scan-depth", "impact", id] as const,
  profiles: (id: string) => ["scan-depth", "profiles", id] as const,
};

export function useKeyReach(id: string) {
  return useQuery({ queryKey: keys.reach(id), queryFn: ({ signal }) => api.get<KeyReach>(`findings/${enc(id)}/key-reach`, undefined, { signal }) });
}

/** Sends the key to the service that issued it; the person agreed in the dialog. */
export function useAskKeyReach(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<KeyReach>(`findings/${enc(id)}/key-reach`, { send_key: true }, { timeoutMs: 100_000 }),
    onSuccess: (r) => qc.setQueryData(keys.reach(id), r),
  });
}

export function useHunt(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (real: boolean) => api.post<HuntResult>(`findings/${enc(id)}/hunt`, { real }, { timeoutMs: 310_000 }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.findings.all() }),
  });
}

export function useImpact(projectId: string, enabled: boolean) {
  return useQuery({ queryKey: keys.impact(projectId), enabled, queryFn: ({ signal }) => api.get<ProjectImpact>(`projects/${enc(projectId)}/impact`, undefined, { signal }) });
}

export function useSaveImpact(projectId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (numbers: ImpactNumbers | null) => api.put<ProjectImpact>(`projects/${enc(projectId)}/impact`, { numbers }),
    onSuccess: (r) => {
      qc.setQueryData(keys.impact(projectId), r);
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
    },
  });
}

export function useScanProfiles(projectId: string | undefined) {
  return useQuery({
    queryKey: keys.profiles(projectId ?? ""),
    enabled: !!projectId,
    queryFn: ({ signal }) => api.get<{ items: ScanProfile[]; notes: string[] }>(`projects/${enc(projectId!)}/scan-profiles`, undefined, { signal }),
  });
}

export function useSaveProfile(projectId: string | undefined) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ name, ...body }: SaveProfile & { name: string }) => api.put<ScanProfile>(`projects/${enc(projectId!)}/scan-profiles/${enc(name)}`, body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.profiles(projectId ?? "") }),
  });
}
