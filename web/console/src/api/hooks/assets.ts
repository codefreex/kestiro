import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { AddAssetRequest, AssetFilters } from "../types";
import { useCursorList } from "./paged";

export function useAssets(filters: AssetFilters = {}) {
  return useCursorList(qk.assets.list(filters), (p, o) => endpoints.assets.list(p, o), filters);
}

export function useAsset(id: string | undefined) {
  return useQuery({ queryKey: qk.assets.detail(id ?? ""), queryFn: ({ signal }) => endpoints.assets.get(id!, { signal }), enabled: !!id });
}

function useAssetMutation<A, R>(fn: (a: A) => Promise<R>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: fn, onSuccess: () => void qc.invalidateQueries({ queryKey: qk.assets.all() }) });
}

export const useAddAsset = () => useAssetMutation((body: AddAssetRequest) => endpoints.assets.add(body));
export const useVerifyAsset = () => useAssetMutation(({ id, method }: { id: string; method?: "auto" | "dns" | "file" | "cloud" }) => endpoints.assets.verify(id, method));
export const useRemoveAsset = () => useAssetMutation((id: string) => endpoints.assets.remove(id));
