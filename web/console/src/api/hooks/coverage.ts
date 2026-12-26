import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { ControlFilters, IntelAlertFilters } from "../types";
import { useCursorList } from "./paged";

export function useCoverage() {
  return useQuery({ queryKey: qk.coverage.map(), queryFn: ({ signal }) => endpoints.coverage.get({ signal }) });
}

export function useControls(filters: ControlFilters = {}) {
  return useCursorList(qk.coverage.controls(filters), (p, o) => endpoints.coverage.controls(p, o), filters);
}

export function usePlaybooks() {
  return useQuery({ queryKey: qk.coverage.playbooks(), queryFn: ({ signal }) => endpoints.coverage.playbooks({ signal }) });
}

export function useSimulatePlaybook() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: endpoints.coverage.simulate, onSuccess: () => void qc.invalidateQueries({ queryKey: qk.coverage.playbooks() }) });
}

export function useIntelAlerts(filters: IntelAlertFilters = {}) {
  return useQuery({
    queryKey: qk.coverage.intelAlerts(filters),
    queryFn: ({ signal }) => endpoints.coverage.intelAlerts(filters, { signal }),
  });
}

export function useAckIntelAlert() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => endpoints.coverage.ackIntelAlert(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.coverage.intelAlerts() }),
  });
}
