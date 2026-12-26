// Data for the code visuals. Keys sit under the existing findings and guard keys, so anything
// that refreshes findings (a scan, a status change, the live event bridge) refreshes the map too.
import { useQuery } from "@tanstack/react-query";
import { api, endpoints, qk, type DecisionCounts, type GuardSession } from "../../api";
import type { CodeMap, FindingFlow } from "./types";

const enc = encodeURIComponent;

export const codemapKeys = {
  map: (projectId: string, scope: "all" | "findings") => [...qk.findings.all(), "codemap", projectId, scope] as const,
  flow: (findingId: string) => [...qk.findings.detail(findingId), "flow"] as const,
  funnel: (hours: number) => [...qk.guard.all(), "decision-funnel", hours] as const,
};

export function fetchCodeMap(projectId: string, scope: "all" | "findings", signal?: AbortSignal) {
  return api.get<CodeMap>(`projects/${enc(projectId)}/codemap`, scope === "all" ? undefined : { scope }, { signal, timeoutMs: 60_000 });
}

/** Every file of the project with its open findings (scope "findings": only files with findings). */
export function useCodeMap(projectId: string | undefined, scope: "all" | "findings" = "all") {
  return useQuery({
    queryKey: codemapKeys.map(projectId ?? "", scope),
    queryFn: ({ signal }) => fetchCodeMap(projectId!, scope, signal),
    enabled: !!projectId,
    staleTime: 15_000,
  });
}

/** How input reaches a finding, worked out from the current code. */
export function useFindingFlow(findingId: string | undefined) {
  return useQuery({
    queryKey: codemapKeys.flow(findingId ?? ""),
    queryFn: ({ signal }) => api.get<FindingFlow>(`findings/${enc(findingId!)}/flow`, undefined, { signal, timeoutMs: 60_000 }),
    enabled: !!findingId,
    staleTime: 30_000,
  });
}

export interface DecisionTotals {
  sessions: number;
  calls: number;
  decisions: DecisionCounts;
  /** True when there were more sessions than the console reads at once (the totals are a floor). */
  partial: boolean;
  since: string;
}

const MAX_PAGES = 25;

/** Adds up the recorded decisions of every agent session that started in the last `hours`. */
export async function fetchDecisionTotals(hours: number, now: Date, signal?: AbortSignal): Promise<DecisionTotals> {
  const since = new Date(now.getTime() - hours * 3600_000).toISOString();
  const decisions: DecisionCounts = { allowed: 0, denied: 0, approved: 0, denied_by_person: 0, timed_out: 0, quarantined: 0, stopped: 0 };
  let cursor: string | undefined;
  let sessions = 0;
  let calls = 0;
  let pages = 0;
  let partial = false;
  for (;;) {
    const page = await endpoints.guard.sessions({ since, limit: 200, cursor }, { signal });
    for (const s of page.items as GuardSession[]) {
      sessions++;
      calls += s.calls;
      for (const k of Object.keys(decisions) as (keyof DecisionCounts)[]) decisions[k] += s.decisions?.[k] ?? 0;
    }
    pages++;
    cursor = page.next_cursor ?? undefined;
    if (!cursor) break;
    if (pages >= MAX_PAGES) {
      partial = true;
      break;
    }
  }
  return { sessions, calls, decisions, partial, since };
}

export function useDecisionTotals(hours = 24) {
  return useQuery({
    queryKey: codemapKeys.funnel(hours),
    queryFn: ({ signal }) => fetchDecisionTotals(hours, new Date(), signal),
    staleTime: 30_000,
  });
}
