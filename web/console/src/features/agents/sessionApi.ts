import { useMutation, useQuery } from "@tanstack/react-query";
import { api, qk, type RepeatResult, type SessionSteps } from "../../api";

// Session replay (docs/api/fragments/sessions.openapi.yaml).

const path = (id: string) => `guard/sessions/${encodeURIComponent(id)}`;

/** A recorded session step by step, with what each step changed. */
export function useSessionSteps(id: string, live = false) {
  return useQuery({
    queryKey: qk.guard.steps(id),
    queryFn: ({ signal }) => api.get<SessionSteps>(`${path(id)}/steps`, undefined, { signal }),
    refetchInterval: live ? 5_000 : false,
  });
}

/** Runs a thread again from its recorded AI answers. */
export function useRepeatSession() {
  return useMutation({ mutationFn: (id: string) => api.post<RepeatResult>(`${path(id)}/repeat`, {}) });
}
