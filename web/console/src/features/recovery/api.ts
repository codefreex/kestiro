import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, useRuntimeEvents } from "../../api";
import type { Job, Page } from "../../api/types";
import type { CheckKind, CheckRun, RecoveryCheck, RecoveryCheckInput, RecoveryPlaces, Repair, Site } from "./types";

// Hooks of docs/api/fragments/resilience.openapi.yaml: backups, early warnings, comparisons of
// payments and orders, unfinished jobs, data health, and connected websites and shops.

const keys = {
  all: ["resilience"] as const,
  list: (kind: CheckKind) => ["resilience", "checks", "list", kind] as const,
  check: (id: string) => ["resilience", "checks", id] as const,
  runs: (id: string) => ["resilience", "checks", id, "runs"] as const,
  repairs: (id: string) => ["resilience", "checks", id, "repairs"] as const,
  places: ["resilience", "places"] as const,
  sites: ["resilience", "sites"] as const,
  site: (id: string) => ["resilience", "sites", id] as const,
};

const at = (id: string, rest = "") => `resilience/checks/${encodeURIComponent(id)}${rest}`;

/** Reads the open page again when a check, a repair or a site changes. */
export function useRecoveryEvents() {
  const qc = useQueryClient();
  useRuntimeEvents((e) => {
    if (/^(recovery_check|early_warning|files|repair|site|approval)\./.test(e.kind)) void qc.invalidateQueries({ queryKey: keys.all });
  });
}

export function useChecks(kind: CheckKind) {
  return useQuery({
    queryKey: keys.list(kind),
    queryFn: ({ signal }) => api.get<Page<RecoveryCheck>>("resilience/checks", { kind, limit: 200 }, { signal }),
    refetchInterval: (q) => (q.state.data?.items.some((c) => c.running || !c.last_run) ? 2_000 : 30_000),
  });
}

export function useCheck(id: string) {
  return useQuery({
    queryKey: keys.check(id),
    queryFn: ({ signal }) => api.get<RecoveryCheck>(at(id), undefined, { signal }),
    refetchInterval: (q) => (q.state.data?.running || (q.state.data && !q.state.data.last_run) ? 1_500 : 15_000),
  });
}

export function useRuns(id: string) {
  return useQuery({ queryKey: keys.runs(id), queryFn: ({ signal }) => api.get<Page<CheckRun>>(at(id, "/runs"), { limit: 50 }, { signal }) });
}

export function useRepairs(id: string) {
  return useQuery({
    queryKey: keys.repairs(id),
    queryFn: ({ signal }) => api.get<Page<Repair>>(at(id, "/repairs"), { limit: 50 }, { signal }),
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.status === "waiting" || r.status === "applying") ? 2_000 : false),
  });
}

export function usePlaces(enabled = true) {
  return useQuery({ queryKey: keys.places, enabled, queryFn: ({ signal }) => api.get<RecoveryPlaces>("resilience/places", undefined, { signal }) });
}

export function useSites() {
  return useQuery({ queryKey: keys.sites, queryFn: ({ signal }) => api.get<Page<Site>>("sites", { limit: 200 }, { signal }) });
}

export function useSite(id: string) {
  return useQuery({ queryKey: keys.site(id), queryFn: ({ signal }) => api.get<Site>(`sites/${encodeURIComponent(id)}`, undefined, { signal }) });
}

function useChange<V, R>(run: (v: V) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: run, onSuccess: () => void qc.invalidateQueries({ queryKey: keys.all }) });
}

export const useSaveCheck = () => useChange(({ id, ...body }: RecoveryCheckInput & { id?: string }) => (id ? api.put<RecoveryCheck>(at(id), body) : api.post<RecoveryCheck>("resilience/checks", body)));
export const useRemoveCheck = () => useChange((id: string) => api.del<void>(at(id)));
export const useRunCheck = () => useChange((id: string) => api.post<Job>(at(id, "/run")));
export const useTestRestore = () => useChange((id: string) => api.post<Job>(at(id, "/restore-test")));
export const useWriteDownRestore = () => useChange(({ id, ...body }: { id: string; minutes: number; passed: boolean; note: string }) => api.post<RecoveryCheck>(at(id, "/tested"), body));
export const useCloseWarning = () => useChange((id: string) => api.post<RecoveryCheck>(at(id, "/close")));
export const usePlanRepair = () => useChange(({ id, choices }: { id: string; choices: Record<string, string> }) => api.post<Repair>(at(id, "/repairs"), { choices }));
export const useApplyRepair = () => useChange((id: string) => api.post<Repair>(`resilience/repairs/${encodeURIComponent(id)}/apply`));
export const useUndoRepair = () => useChange((id: string) => api.post<Repair>(`resilience/repairs/${encodeURIComponent(id)}/undo`));
export const useStepDone = () => useChange(({ id, step }: { id: string; step: number }) => api.post<Repair>(`resilience/repairs/${encodeURIComponent(id)}/steps/${step}/done`));
export const useLookAtSite = () => useChange((id: string) => api.post<Job>(`sites/${encodeURIComponent(id)}/look`));
export const useRecordSite = () => useChange((id: string) => api.post<Site>(`sites/${encodeURIComponent(id)}/record`));
