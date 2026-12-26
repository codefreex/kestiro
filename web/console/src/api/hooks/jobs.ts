import { useQuery } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";

/** Polls every 1.5 s until the job is done, failed or cancelled. */
export function useJob(id: string | undefined) {
  return useQuery({
    queryKey: qk.jobs.detail(id ?? ""),
    queryFn: ({ signal }) => endpoints.jobs.get(id!, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && ["queued", "running"].includes(q.state.data.status) ? 1500 : false),
  });
}
