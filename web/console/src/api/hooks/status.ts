import { useQuery } from "@tanstack/react-query";
import { endpoints } from "../endpoints";
import { qk } from "../keys";

/** GET /status, polled every 15 s. The shell, overview and kill switch read it. */
export function useStatus(options: { refetchInterval?: number | false; enabled?: boolean } = {}) {
  return useQuery({
    queryKey: qk.status(),
    queryFn: ({ signal }) => endpoints.status.get({ signal }),
    refetchInterval: options.refetchInterval ?? 15_000,
    enabled: options.enabled,
  });
}
