import { QueryClient } from "@tanstack/react-query";
import { isApiError } from "./client";

/** Errors that will not get better by retrying straight away. */
function permanent(e: unknown): boolean {
  if (!isApiError(e)) return false;
  return ["unreachable", "unauthorized", "forbidden", "not_found", "invalid", "conflict", "budget", "aborted"].includes(e.kind);
}

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        // Kestiro runs on this machine: being offline from the internet does not stop it, so
        // never pause queries on navigator.onLine (TanStack's default "online" mode would).
        networkMode: "always",
        staleTime: 10_000,
        gcTime: 5 * 60_000,
        refetchOnWindowFocus: true,
        retry: (count, e) => !permanent(e) && count < 2,
        retryDelay: (n) => Math.min(1000 * 2 ** n, 8000),
      },
      mutations: {
        networkMode: "always",
        retry: false,
      },
    },
  });
}
