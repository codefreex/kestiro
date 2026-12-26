import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { ListParams, ScanStatus, StartScanRequest } from "../types";
import { useCursorList } from "./paged";

export function useScans(params: ListParams & { project?: string; status?: ScanStatus } = {}) {
  return useCursorList(qk.scans.list(params), (p, o) => endpoints.scans.list(p, o), params);
}

/** Polls every 2 s while the scan runs. */
export function useScan(id: string | undefined) {
  return useQuery({
    queryKey: qk.scans.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.scans.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ["queued", "running"].includes(q.state.data.status) ? 2000 : false),
  });
}

export function useStartScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ projectId, ...body }: StartScanRequest & { projectId: string }) => endpoints.scans.start(projectId, body),
    onSuccess: (scan) => {
      qc.setQueryData(qk.scans.detail(scan.id), scan);
      void qc.invalidateQueries({ queryKey: qk.scans.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useCancelScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: endpoints.scans.cancel,
    onSuccess: (scan) => {
      qc.setQueryData(qk.scans.detail(scan.id), scan);
      void qc.invalidateQueries({ queryKey: qk.scans.all() });
    },
  });
}

/** Reproduces the scan's critical and high findings, or continues where that stopped. */
export function useVerifyScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: endpoints.scans.verify,
    onSuccess: (scan) => {
      qc.setQueryData(qk.scans.detail(scan.id), scan);
      void qc.invalidateQueries({ queryKey: qk.scans.all() });
    },
  });
}

/**
 * Cost plan for a scan (POST /projects/{id}/scans/plan). It changes nothing and makes no model
 * calls, so it is read like a query and refreshes when the kinds or budget change.
 */
export function useScanPlan(projectId: string | undefined, body: StartScanRequest, options: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.scans.plan(projectId ?? "", body),
    queryFn: () => endpoints.scans.plan(projectId!, body),
    enabled: !!projectId && (options.enabled ?? true),
    staleTime: 30_000,
  });
}
