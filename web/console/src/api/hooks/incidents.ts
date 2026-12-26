import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { IncidentStatus, ListParams } from "../types";
import { useCursorList } from "./paged";

export function useIncidents(params: ListParams & { status?: IncidentStatus } = {}) {
  return useCursorList(qk.incidents.list(params), (p, o) => endpoints.incidents.list(p, o), params);
}

export function useIncident(id: string | undefined) {
  return useQuery({ queryKey: qk.incidents.detail(id ?? ""), queryFn: ({ signal }) => endpoints.incidents.get(id!, { signal }), enabled: !!id });
}

export function useIncidentTimeline(id: string | undefined) {
  return useCursorList(qk.incidents.timeline(id ?? ""), (p, o) => endpoints.incidents.timeline(id!, p, o), {}, { enabled: !!id });
}

export function useIncidentDeadlines(id: string | undefined) {
  return useQuery({
    queryKey: qk.incidents.deadlines(id ?? ""),
    queryFn: ({ signal }) => endpoints.incidents.deadlines(id!, { signal }),
    enabled: !!id,
    refetchInterval: 60_000,
  });
}

export function useMarkDeadlineFiled() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ incidentId, deadlineId, reference, by }: { incidentId: string; deadlineId: string; reference: string; by?: string }) =>
      endpoints.incidents.markFiled(incidentId, deadlineId, reference, by),
    onSuccess: (_d, v) => {
      void qc.invalidateQueries({ queryKey: qk.incidents.deadlines(v.incidentId) });
      void qc.invalidateQueries({ queryKey: qk.incidents.detail(v.incidentId) });
      void qc.invalidateQueries({ queryKey: qk.incidents.timeline(v.incidentId) });
    },
  });
}

/** The draft notice for one deadline (markdown). Kestiro drafts; a person files. */
export function useDeadlineDraft(incidentId: string | undefined, deadlineId: string | undefined) {
  return useQuery({
    queryKey: qk.incidents.draft(incidentId ?? "", deadlineId ?? ""),
    queryFn: ({ signal }) => endpoints.incidents.draft(incidentId!, deadlineId!, { signal }),
    enabled: !!incidentId && !!deadlineId,
  });
}
