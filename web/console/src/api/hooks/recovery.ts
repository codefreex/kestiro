import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { confirmWithDevice } from "../deviceConfirm";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { ApplyRecoveryRequest, ListParams, RecoveryAction, RecoveryStatus } from "../types";
import { useCursorList } from "./paged";

const ACTIVE: RecoveryStatus[] = ["building", "applying", "undoing"];

export function useCaptureSources() {
  return useQuery({ queryKey: qk.recovery.sources(), queryFn: ({ signal }) => endpoints.recovery.sources({ signal }) });
}

export function useCheckCaptureSource() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: endpoints.recovery.checkSource, onSuccess: () => void qc.invalidateQueries({ queryKey: qk.recovery.sources() }) });
}

export function useRecoverySessions(params: ListParams & { agent?: string; source?: string } = {}) {
  return useCursorList(qk.recovery.sessions(params), (p, o) => endpoints.recovery.sessions(p, o), params);
}

export function useRecoveries(params: ListParams & { status?: RecoveryStatus } = {}) {
  return useCursorList(qk.recovery.list(params), (p, o) => endpoints.recovery.list(p, o), params);
}

/** Polls every 2 s while the preview is being built or the plan applied or undone. */
export function useRecovery(id: string | undefined) {
  return useQuery({
    queryKey: qk.recovery.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.recovery.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ACTIVE.includes(q.state.data.status) ? 2000 : false),
  });
}

export function useRecoveryPreview(id: string | undefined, params: ListParams & { action?: RecoveryAction } = {}) {
  return useQuery({
    queryKey: qk.recovery.preview(id ?? "", params),
    queryFn: ({ signal }) => endpoints.recovery.preview(id!, params, { signal }),
    enabled: !!id,
  });
}

function useRecoveryMutation<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  // Also after a refusal: the plan may have changed, and the page has to show the new one.
  return useMutation({ mutationFn: fn, onSettled: () => void qc.invalidateQueries({ queryKey: qk.recovery.all() }) });
}

export const useCreateRecovery = () => useRecoveryMutation(endpoints.recovery.create);
export const useApplyRecovery = () => useRecoveryMutation(({ id, ...body }: ApplyRecoveryRequest & { id: string }) => endpoints.recovery.apply(id, body));
export const useUndoRecovery = () => useRecoveryMutation(({ id, reason }: { id: string; reason: string }) => confirmWithDevice((approvalId) => endpoints.recovery.undo(id, reason, approvalId)));
export const useContinueRecovery = () => useRecoveryMutation((id: string) => endpoints.recovery.resume(id));
export const useVerifyRecovery = () => useRecoveryMutation((id: string) => endpoints.recovery.verify(id));
