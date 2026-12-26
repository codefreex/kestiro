import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { Fix, FixFilters } from "../types";
import { useCursorList } from "./paged";

const ACTIVE = ["queued", "generating", "testing"];

export function useFixes(filters: FixFilters = {}) {
  return useCursorList(qk.fixes.list(filters), (p, o) => endpoints.fixes.list(p, o), filters);
}

/** Polls every 2 s while candidates are being made or tested. */
export function useFix(id: string | undefined) {
  return useQuery({
    queryKey: qk.fixes.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.fixes.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ACTIVE.includes(q.state.data.status) ? 2000 : false),
  });
}

export function useFixDiff(id: string | undefined, candidateNo: number | undefined) {
  return useQuery({
    queryKey: qk.fixes.diff(id ?? "", candidateNo ?? 0),
    queryFn: ({ signal }) => endpoints.fixes.diff(id!, candidateNo!, { signal }),
    enabled: !!id && !!candidateNo,
    staleTime: Infinity,
  });
}

export function useFixTests(id: string | undefined, candidateNo: number | undefined) {
  return useQuery({
    queryKey: qk.fixes.tests(id ?? "", candidateNo ?? 0),
    queryFn: ({ signal }) => endpoints.fixes.tests(id!, candidateNo!, { signal }),
    enabled: !!id && !!candidateNo,
  });
}

/** A change of one fix: the answer is the fix as it is now. */
export function useFixChange<A>(change: (a: A) => Promise<Fix>) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: change,
    onSuccess: (fix) => {
      qc.setQueryData(qk.fixes.detail(fix.id), fix);
      void qc.invalidateQueries({ queryKey: qk.fixes.all() });
      void qc.invalidateQueries({ queryKey: qk.approvals.all() });
    },
  });
}

export const useOpenFixPullRequest = () =>
  useFixChange(({ id, candidateNo, ready }: { id: string; candidateNo: number; ready?: boolean }) => endpoints.fixes.openPullRequest(id, candidateNo, ready));
