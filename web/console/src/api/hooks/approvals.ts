import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { approveWithDevice } from "../deviceConfirm";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { DecideApprovalRequest, ListParams } from "../types";
import { useCursorList } from "./paged";

export function useApprovals(params: ListParams & { state?: "pending" | "decided" | "all" } = { state: "pending" }) {
  return useCursorList(qk.approvals.list(params), (p, o) => endpoints.approvals.list(p, o), params, { refetchInterval: 15_000 });
}

export function useApproval(id: string | undefined) {
  return useQuery({ queryKey: qk.approvals.detail(id ?? ""), queryFn: ({ signal }) => endpoints.approvals.get(id!, { signal }), enabled: !!id });
}

export function useDecideApproval() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, ...body }: DecideApprovalRequest & { id: string }) => approveWithDevice(id, () => endpoints.approvals.decide(id, body), body.reason),
    onSuccess: (a) => {
      qc.setQueryData(qk.approvals.detail(a.id), a);
      void qc.invalidateQueries({ queryKey: qk.approvals.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
    // A 409 means someone else decided or it expired: refresh so the card shows the real state.
    onError: (_e, v) => void qc.invalidateQueries({ queryKey: qk.approvals.detail(v.id) }),
  });
}
