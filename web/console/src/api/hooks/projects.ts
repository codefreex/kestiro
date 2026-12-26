import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";
import type { ListParams } from "../types";
import { useCursorList } from "./paged";

export function useProjects(params: ListParams = {}) {
  return useCursorList(qk.projects.list(params), (p, o) => endpoints.projects.list(p, o), params);
}

export function useProject(id: string | undefined) {
  return useQuery({
    queryKey: qk.projects.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.projects.get(id!, { signal }),
    enabled: !!id,
  });
}

export function useCreateProject() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: endpoints.projects.create,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.projects.all() });
      void qc.invalidateQueries({ queryKey: qk.status() });
    },
  });
}
