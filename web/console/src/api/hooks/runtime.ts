import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";

/** Temporary block rules (GET /runtime/block-rules). */
export function useBlockRules(state: "active" | "ended" | "all" = "active") {
  return useQuery({ queryKey: qk.runtime.blockRules({ state }), queryFn: ({ signal }) => endpoints.runtime.blockRules({ state }, { signal }) });
}

export function useRemoveBlockRule() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => endpoints.runtime.removeBlockRule(id, reason),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.runtime.all() }),
  });
}
