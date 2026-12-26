import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { BulkStatusRequest, FindingFilters, FindingPage, SavedViewInput, UpdateFindingRequest } from "../types";
import { useCursorList } from "./paged";

export function useFindings(filters: FindingFilters = {}) {
  return useCursorList<FindingPage["items"][number], FindingFilters, FindingPage>(
    qk.findings.list(filters),
    (p, o) => endpoints.findings.list(p, o),
    filters,
  );
}

export function useFinding(id: string | undefined) {
  return useQuery({
    queryKey: qk.findings.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.findings.get(id!, { signal }),
    enabled: !!id,
  });
}

export function useUpdateFinding() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: UpdateFindingRequest & { id: string }) => endpoints.findings.update(id, body),
    onSuccess: (f) => {
      qc.setQueryData(qk.findings.detail(f.uid), f);
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useVerifyFinding() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => endpoints.findings.verify(id),
    onSuccess: (_job, id) => void qc.invalidateQueries({ queryKey: qk.findings.detail(id) }),
  });
}

export function useStartFix() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: { id: string; candidates?: number; budget_usd?: number }) => endpoints.findings.startFix(id, body),
    onSuccess: (fix) => {
      qc.setQueryData(qk.fixes.detail(fix.id), fix);
      void qc.invalidateQueries({ queryKey: qk.fixes.all() });
      void qc.invalidateQueries({ queryKey: qk.findings.detail(fix.finding_uid) });
    },
  });
}

/* ---- bulk status changes (POST /findings/bulk) with a server-side undo token ---- */

export function useBulkUpdateFindings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: BulkStatusRequest) => endpoints.findings.bulkUpdate(body),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

export function useUndoBulkFindings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (undoToken: string) => endpoints.findings.undoBulk(undoToken),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}

/* ---- saved views ---- */

export function useFindingViews() {
  return useQuery({ queryKey: qk.findings.views(), queryFn: ({ signal }) => endpoints.findings.views({ signal }) });
}

export function useSaveFindingView() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: SavedViewInput) => endpoints.findings.saveView(body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.findings.views() }),
  });
}

export function useDeleteFindingView() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => endpoints.findings.deleteView(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.findings.views() }),
  });
}
